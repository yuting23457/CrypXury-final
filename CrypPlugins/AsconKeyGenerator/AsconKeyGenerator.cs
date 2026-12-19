using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.AsconKeyGenerator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("AsconKeyGenerator", "Subtract one number from another", "AconKeyGenerator/userdoc.xml", new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class AsconKeyGenerator : ICrypComponent
    {
        #region Private Variables
        private readonly AsconKeyGeneratorSettings _settings = new AsconKeyGeneratorSettings();
        private readonly RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider();
        #endregion

        #region Data Properties

        [PropertyInfo(Direction.OutputData, "Generated 128-bit Key", "The generated random Ascon key (16 bytes).")]
        public string KeyOutput { get; set; }

        [PropertyInfo(Direction.OutputData, "Generated 128-bit Nonce", "The generated random Ascon nonce (16 bytes).")]
        public string NonceOutput { get; set; }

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

            byte[] key = new byte[16];
            byte[] nonce = new byte[16];

            rng.GetBytes(key);
            rng.GetBytes(nonce);

            if (_settings.OutputFormat == OutputFormat.Hex)
            {
                KeyOutput = BitConverter.ToString(key).Replace("-", "");
                NonceOutput = BitConverter.ToString(nonce).Replace("-", "");
            }
            else // Base64
            {
                KeyOutput = Convert.ToBase64String(key);
                NonceOutput = Convert.ToBase64String(nonce);
            }

            GuiLogMessage("Generated new 128-bit Ascon key and nonce.", NotificationLevel.Info);

            OnPropertyChanged(nameof(KeyOutput));
            OnPropertyChanged(nameof(NonceOutput));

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
