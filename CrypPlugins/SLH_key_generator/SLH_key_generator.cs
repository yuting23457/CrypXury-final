using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.SLH_key_generator
{
    [Author("ACS", "edu", "ntcu", "")]
    [PluginInfo("SLH_key_generator",
        "Simulate the key generation process of SLH-DSA.",
        "SLH_key_generator/userdoc.xml",
        new[] { "SLH_key_generator/Images/slhkeygenerator.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class SLH_key_generator : ICrypComponent
    {
        #region Private Variables

        private readonly SLH_key_generatorSettings _settings = new SLH_key_generatorSettings();

        private string _publicKey;
        private string _privateKey;
        private string _parameters;

        #endregion

        #region Data Properties

        [PropertyInfo(Direction.OutputData, "Public Key", "Generated simulated public key", false)]
        public string PublicKey
        {
            get => _publicKey;
            private set
            {
                _publicKey = value;
                OnPropertyChanged(nameof(PublicKey));
            }
        }

        [PropertyInfo(Direction.OutputData, "Private Key", "Generated simulated private key", false)]
        public string PrivateKey
        {
            get => _privateKey;
            private set
            {
                _privateKey = value;
                OnPropertyChanged(nameof(PrivateKey));
            }
        }

        [PropertyInfo(Direction.OutputData, "Parameters", "Selected key generation parameters for AI explanation", false)]
        public string Parameters
        {
            get => _parameters;
            private set
            {
                _parameters = value;
                OnPropertyChanged(nameof(Parameters));
            }
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution()
        {
        }

       
        public void Execute()
        {
            ProgressChanged(0, 1);

            try
            {
                string prefix = _settings.UseDetailedFormat ? "SLH-DSA-KEY" : "SLH-DSA";
                string suffix = DateTime.Now.Ticks.ToString("X");

                string levelText = "128";
                switch(_settings.SecurityLevelIndex)
                {
                    case 1:
                        levelText = "192";
                        break;
                    case 2:
                        levelText = "256";
                        break;
                }

                Parameters =
                $@"Key Generation Parameters:
                Security Level: {levelText}";

                PublicKey = $"{prefix}-{levelText}-PUBLIC-{suffix}";
                PrivateKey = $"{prefix}-{levelText}-PRIVATE-{suffix}";

                GuiLogMessage($"Generated Public Key: {PublicKey}", NotificationLevel.Info);
                GuiLogMessage($"Generated Private Key: {PrivateKey}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                PublicKey = string.Empty;
                PrivateKey = string.Empty;

                Parameters = string.Empty;

                GuiLogMessage($"Execution failed: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }
        

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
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