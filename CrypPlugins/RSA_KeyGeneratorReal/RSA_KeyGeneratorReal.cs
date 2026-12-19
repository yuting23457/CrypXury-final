using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.OpenSsl;

namespace CrypTool.Plugins.RSAKeyGeneratorReal
{
    [Author("Your Name", "you@example.com", "Your Org", "https://example.com")]
    [PluginInfo("RSA Key Generator (Real)", "Generates RSA key pairs in PEM/Base64", "RSAKeyGeneratorReal/userdoc.xml", new[] { "RSA_KeyGeneratorReal/Images/icon.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class RSAKeyGeneratorReal : ICrypComponent
    {
        // 注意：這裡要能讓 CrypTool 把 UI 的 settings 實例注入進來
        private RSAKeyGeneratorRealSettings settings = new RSAKeyGeneratorRealSettings();

        public ISettings Settings
        {
            get => settings;
            set => settings = (RSAKeyGeneratorRealSettings)value;
        }

        #region Properties
        [PropertyInfo(Direction.OutputData, "Private Key (PEM)", "Generated RSA Private Key in PEM format", true)]
        public string PrivateKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key (PEM)", "Generated RSA Public Key in PEM format", true)]
        public string PublicKey { get; set; }
        #endregion

        #region Standard CrypTool Plugin Stuff
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }
        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                // 1) 先從 settings 取得 bits，並記錄用來 debug
                int keySize = settings?.GetKeySizeBits() ?? 2048;
                GuiLogMessage($"RSA KeyGen: raw settings.KeySize = '{settings?.KeySize}', parsed = {keySize}", NotificationLevel.Debug);

                // 2) 再次保護：確保 keySize >= 512（或你想要的最小值）
                if (keySize < 512)
                {
                    GuiLogMessage($"Key size {keySize} too small, using fallback 2048.", NotificationLevel.Warning);
                    keySize = 2048;
                }

                // 3) 產生金鑰對
                var random = new SecureRandom(new CryptoApiRandomGenerator()); // 更可靠的 SecureRandom
                var keyGen = new RsaKeyPairGenerator();
                keyGen.Init(new KeyGenerationParameters(random, keySize));
                AsymmetricCipherKeyPair kp = keyGen.GenerateKeyPair();

                // 4) 轉成 PEM
                PrivateKey = ToPem(kp.Private);
                PublicKey = ToPem(kp.Public);

                OnPropertyChanged(nameof(PrivateKey));
                OnPropertyChanged(nameof(PublicKey));
                GuiLogMessage($"RSA {keySize}-bit key pair generated.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"RSA Key Generation failed: {ex.Message}", NotificationLevel.Error);
            }
            ProgressChanged(1, 1);
        }

        private string ToPem(AsymmetricKeyParameter key)
        {
            using (var sw = new StringWriter())
            {
                var pem = new Org.BouncyCastle.OpenSsl.PemWriter(sw);
                pem.WriteObject(key);
                pem.Writer.Flush();
                return sw.ToString();
            }
        }
    }
}
