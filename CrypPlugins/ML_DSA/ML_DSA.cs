using System;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.ML_DSA
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA", "Performs ML-DSA Signing and Verification", "ML_DSA/userdoc.xml", new[] { "ML_DSA/Images/ml-dsa.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA : ICrypComponent
    {
        private readonly ML_DSASettings _settings = new ML_DSASettings();

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "Message to sign and verify")]
        public string Message { get; set; } = "Hello";

        [PropertyInfo(Direction.OutputData, "Verification Result", "True if signature is verified successfully")]
        public bool VerificationResult { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature (hex)", "Generated signature in hex")]
        public string SignatureHex { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key (hex)", "Public key in hex (first 100 chars)")]
        public string PublicKeyHex { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key (hex)", "Private key in hex (first 100 chars)")]
        public string PrivateKeyHex { get; set; }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;
        public UserControl Presentation => null;
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var data = Encoding.UTF8.GetBytes(Message);
                var random = new SecureRandom();

                var method = _settings.SelectedMethod;
                var param = MLDsaParameters.ml_dsa_44;
                if (method == "ml_dsa_65") param = MLDsaParameters.ml_dsa_65;
                else if (method == "ml_dsa_87") param = MLDsaParameters.ml_dsa_87;

                var keyGenParameters = new MLDsaKeyGenerationParameters(random, param);
                var keyPairGen = new MLDsaKeyPairGenerator();
                keyPairGen.Init(keyGenParameters);
                var keyPair = keyPairGen.GenerateKeyPair();

                var pubKey = (MLDsaPublicKeyParameters)keyPair.Public;
                var privKey = (MLDsaPrivateKeyParameters)keyPair.Private;

                var signer = new MLDsaSigner(param, deterministic: true);
                signer.Init(true, privKey);
                signer.BlockUpdate(data, 0, data.Length);
                var signature = signer.GenerateSignature();

                var verifier = new MLDsaSigner(param, deterministic: true);
                verifier.Init(false, pubKey);
                verifier.BlockUpdate(data, 0, data.Length);
                var verified = verifier.VerifySignature(signature);

                VerificationResult = verified;
                SignatureHex = BitConverter.ToString(signature).Replace("-", "");
                PublicKeyHex = BitConverter.ToString(pubKey.GetEncoded()).Replace("-", "").Substring(0, 100);
                PrivateKeyHex = BitConverter.ToString(privKey.GetEncoded()).Replace("-", "").Substring(0, 100);

                OnPropertyChanged("VerificationResult");
                OnPropertyChanged("SignatureHex");
                OnPropertyChanged("PublicKeyHex");
                OnPropertyChanged("PrivateKeyHex");

                GuiLogMessage($"Signature verified: {verified}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Execution failed: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }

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
