using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Math;

namespace DSAKeyGenerator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("DSASignature.Properties.Resources", "KeyCaption", "KeyTooltip", "DSASignature/userdoc.xml", new[] { "DSASignature/images/key.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class DSAKeyGenerator : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.InputData, "Prime p", "Input prime number p.")]
        public Org.BouncyCastle.Math.BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.InputData, "Prime q", "Input prime number q.")]
        public Org.BouncyCastle.Math.BigInteger PrimeQ { get; set; }

        [PropertyInfo(Direction.InputData, "Generator g", "Input generator g.")]
        public Org.BouncyCastle.Math.BigInteger GeneratorG { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key x", "Generated private key x.")]
        public Org.BouncyCastle.Math.BigInteger PrivateKeyX { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key y", "Generated public key y.")]
        public Org.BouncyCastle.Math.BigInteger PublicKeyY { get; set; }

        #endregion

        #region Settings

        private readonly DSAKeyGeneratorSettings settings = new DSAKeyGeneratorSettings();

        public ISettings Settings => settings;

        public System.Windows.Controls.UserControl Presentation => null;

        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public void Execute()
        {
            GuiLogMessage($"Starting execution with parameters: p={PrimeP}, q={PrimeQ}, g={GeneratorG}", NotificationLevel.Info);

            try
            {
                GenerateKeys();
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating DSA keys: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void GenerateKeys()
        {
            GuiLogMessage($"Starting key generation with parameters p={PrimeP}, q={PrimeQ}, g={GeneratorG}", NotificationLevel.Info);

            try
            {
                if (PrimeP == null || PrimeQ == null || GeneratorG == null)
                {
                    throw new ArgumentException("Parameters p, q, and g must be provided.");
                }

                // Verify if g is valid
                ValidateDSAParameters(PrimeP, PrimeQ, GeneratorG);

                // Generate DSA parameters
                var dsaParams = new DsaParameters(PrimeP, PrimeQ, GeneratorG);

                var dsaKeyPairGenerator = new DsaKeyPairGenerator();
                var keyGenerationParameters = new DsaKeyGenerationParameters(new SecureRandom(), dsaParams);
                dsaKeyPairGenerator.Init(keyGenerationParameters);

                var keyPair = dsaKeyPairGenerator.GenerateKeyPair();
                var privateKey = (DsaPrivateKeyParameters)keyPair.Private;
                var publicKey = (DsaPublicKeyParameters)keyPair.Public;

                PrivateKeyX = privateKey.X;
                PublicKeyY = publicKey.Y;

                // Notify the system that properties have changed
                OnPropertyChanged(nameof(PrivateKeyX));
                OnPropertyChanged(nameof(PublicKeyY));

                GuiLogMessage("Key generation completed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating DSA keys: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void ValidateDSAParameters(Org.BouncyCastle.Math.BigInteger p, Org.BouncyCastle.Math.BigInteger q, Org.BouncyCastle.Math.BigInteger g)
        {
            if (!g.ModPow(q, p).Equals(Org.BouncyCastle.Math.BigInteger.One))
            {
                throw new ArgumentException("Generator g is not valid for the given p and q.");
            }
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        public void Dispose() { }
        public void Initialize()
        {
            GuiLogMessage("Initializing with default values.", NotificationLevel.Info);
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() { }
        public void WriteOutput(string output, NotificationLevel type) { }
    }
}

