using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;

namespace DSAParameterGenerator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("DSASignature.Properties.Resources", "ParameterCaption", "ParameterTooltip", "DSASignature/userdoc.xml", new[] { "DSASignature/images/parameter.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class DSAParameterGenerator : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.OutputData, "Prime p", "Generated prime number p.")]
        public BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.OutputData, "Prime q", "Generated prime number q.")]
        public BigInteger PrimeQ { get; set; }

        [PropertyInfo(Direction.OutputData, "Generator g", "Generated generator g.")]
        public BigInteger GeneratorG { get; set; }

        #endregion

        #region Settings

        private readonly DSAParameterGeneratorSettings settings = new DSAParameterGeneratorSettings();

        public ISettings Settings => settings;

        public System.Windows.Controls.UserControl Presentation => null;

        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public void Execute()
        {
            GuiLogMessage($"Starting execution with settings: PrimeQBits={settings.PrimeQBits}, PrimePBits={settings.PrimePBits}", NotificationLevel.Info);

            try
            {
                // Log the settings values before generation
                GuiLogMessage($"Settings: PrimeQBits={settings.PrimeQBits}, PrimePBits={settings.PrimePBits}", NotificationLevel.Info);
                GenerateParameters();
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating DSA parameters: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void GenerateParameters()
        {
            GuiLogMessage($"Starting parameter generation with PrimeQBits={settings.PrimeQBits} and PrimePBits={settings.PrimePBits}", NotificationLevel.Info);

            try
            {
                // Log the actual values being used
                GuiLogMessage($"Internal Values - PrimeQBits: {settings.PrimeQBits}, PrimePBits: {settings.PrimePBits}", NotificationLevel.Info);

                if (settings.PrimeQBits <= 0 || settings.PrimePBits <= 0)
                {
                    throw new ArgumentException("PrimeQBits and PrimePBits must be greater than zero.");
                }

                // Validate the values
                ValidateParameters(settings.PrimePBits, settings.PrimeQBits);

                // Generate DSA parameters using BouncyCastle
                var dsaGen = new DsaParametersGenerator();
                dsaGen.Init(settings.PrimePBits, 20, new SecureRandom());
                var parameters = dsaGen.GenerateParameters();

                // Directly use Org.BouncyCastle.Math.BigInteger for the parameters
                PrimeP = parameters.P;
                PrimeQ = parameters.Q;
                GeneratorG = parameters.G;

                // Notify the system that properties have changed
                OnPropertyChanged(nameof(PrimeP));
                OnPropertyChanged(nameof(PrimeQ));
                OnPropertyChanged(nameof(GeneratorG));

                GuiLogMessage("Parameter generation completed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating DSA parameters: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void ValidateParameters(int primePBits, int primeQBits)
        {
            if ((primePBits == 1024 && primeQBits != 160) ||
                (primePBits == 2048 && primeQBits != 224 && primeQBits != 256) ||
                (primePBits == 3072 && primeQBits != 256))
            {
                throw new ArgumentException("Invalid combination of PrimePBits and PrimeQBits.");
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
            GuiLogMessage($"Initializing with default values: PrimeQBits={settings.PrimeQBits}, PrimePBits={settings.PrimePBits}", NotificationLevel.Info);
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() { }
        public void WriteOutput(string output, NotificationLevel type) { }
    }
}
