using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Generators;
using System;
using CrypTool.Plugins.HybridKeyGenerator;

namespace CrypTool.Plugins.Hybrid
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("Hybrid Key Generator", "ML-KEM key pair generator for hybrid encryption", "HybridKeyGenerator/userdoc.xml", new[] { "HybridKeyGenerator/images/HybridKeyGenerator.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernSymmetric)]
    public class HybridKeyGenerator : ICrypComponent
    {
        private readonly HybridKeyGeneratorSettings _settings = new HybridKeyGeneratorSettings();
        private AsymmetricCipherKeyPair _keyPair;

        [PropertyInfo(Direction.OutputData, "Public Key", "ML-KEM public key (Base64 format)")]
        public string PublicKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key", "ML-KEM private key (Base64 format)")]
        public string PrivateKey { get; set; }

        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                GenerateKeyPair();
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Key generation failed: {ex.Message}", NotificationLevel.Error);
                return;
            }
            ProgressChanged(1, 1);
        }

        private void GenerateKeyPair()
        {
            var param = GetMLKemParameters();
            var random = new SecureRandom();
            var keyGenParams = new MLKemKeyGenerationParameters(random, param);
            var keyPairGen = new MLKemKeyPairGenerator();
            keyPairGen.Init(keyGenParams);
            _keyPair = keyPairGen.GenerateKeyPair();

            MLKemPublicKeyParameters publicKey = (MLKemPublicKeyParameters)_keyPair.Public;
            MLKemPrivateKeyParameters privateKey = (MLKemPrivateKeyParameters)_keyPair.Private;

            PublicKey = Convert.ToBase64String(publicKey.GetEncoded());
            PrivateKey = Convert.ToBase64String(privateKey.GetEncoded());

            OnPropertyChanged(nameof(PublicKey));
            OnPropertyChanged(nameof(PrivateKey));

            string kemType = _settings.MlkemType == 0 ? "ML-KEM-512" :
                           _settings.MlkemType == 1 ? "ML-KEM-768" : "ML-KEM-1024";

            GuiLogMessage($"{kemType} key pair generated successfully.", NotificationLevel.Info);
        }

        private MLKemParameters GetMLKemParameters()
        {
            switch (_settings.MlkemType)
            {
                case 0:
                    return MLKemParameters.ml_kem_512;
                case 1:
                    return MLKemParameters.ml_kem_768;
                case 2:
                    return MLKemParameters.ml_kem_1024;
                default:
                    return MLKemParameters.ml_kem_512;
            }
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

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
    }

}
