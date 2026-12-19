using System;
using System.ComponentModel;
using System.IO;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Crypto.Digests;

namespace CrypTool.Plugins.RSA_DecryptOAEP
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo(
        "RSA Decrypt (OAEP)",
        "Performs RSA decryption using OAEP (SHA-256) padding according to PKCS#1 v2.2",
        "RSA_DecryptOAEP/userdoc.xml",
        new[] { "RSA_DecryptOAEP/Images/decrypt.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class RSA_DecryptOAEP : ICrypComponent
    {
        #region Private Variables

        private readonly RSADecryptOAEPSettings settings = new RSADecryptOAEPSettings();

        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Ciphertext", "RSA encrypted data as byte array")]
        public byte[] Ciphertext { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key (PEM)", "RSA private key in PEM format")]
        public string PrivateKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Plaintext", "Decrypted data as byte array")]
        public byte[] Plaintext { get; set; }

        #endregion

        #region IPlugin Members

        public ISettings Settings => settings;

        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                if (Ciphertext == null || Ciphertext.Length == 0)
                {
                    GuiLogMessage("Ciphertext input is empty.", NotificationLevel.Error);
                    return;
                }

                if (string.IsNullOrEmpty(PrivateKey))
                {
                    GuiLogMessage("Private key input is empty.", NotificationLevel.Error);
                    return;
                }

                // 解析 PEM 私鑰
                var pemReader = new PemReader(new StringReader(PrivateKey));
                var keyObject = pemReader.ReadObject();

                if (keyObject is AsymmetricCipherKeyPair keyPair)
                    keyObject = keyPair.Private;

                var privateKeyParam = (AsymmetricKeyParameter)keyObject;

                // 建立 RSA OAEP 解密引擎 (SHA-256)
                var decryptEngine = new OaepEncoding(new RsaEngine(), new Sha256Digest());
                decryptEngine.Init(false, privateKeyParam);

                // 解密
                Plaintext = decryptEngine.ProcessBlock(Ciphertext, 0, Ciphertext.Length);
                OnPropertyChanged(nameof(Plaintext));

                GuiLogMessage("RSA OAEP decryption successful.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"RSA OAEP decryption failed: {ex.Message}", NotificationLevel.Error);
            }
            finally
            {
                ProgressChanged(1, 1);
            }
        }

        public void PostExecution() { }

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        #endregion

        #region Event Handling

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion
    }
}
