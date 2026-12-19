using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.Windows.Controls;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using System.Threading;


namespace CrypTool.Plugins.EdDSAKeyGeneration
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("EdDSA Key Generation", "Generates EdDSA keys", "EdDSAKeyGeneration/userdoc.xml", new[] { "EdDSAKeyGeneration/eddsakeygen.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class EdDSAKeyGeneration : ICrypComponent
    {
        private string curve;
        private string prk;
        private string pbk;
        private bool isPaused = true;
        private bool _canExecute = false;
        #region Data Properties
        [PropertyInfo(Direction.OutputData, "Curve", "The elliptic curve to be used.")]
        public string Curve
        {
            get => curve;
            set
            {
                curve = value;
                OnPropertyChanged(nameof(Curve));
            }
        }

        [PropertyInfo(Direction.OutputData, "Private Key", "The generated private key.")]
        public string PrivateKey
        {
            get => prk;
            set
            {
                prk = value;
                OnPropertyChanged(nameof(PrivateKey));
            }
        }

            [PropertyInfo(Direction.OutputData, "Public Key", "The generated public key.")]
        public string PublicKey
        {
            get => pbk;
            set
            {
                pbk = value;
                OnPropertyChanged(nameof(PublicKey));
            }
        }
        #endregion

        #region Settings
        private readonly EdDSAKeyGenerationSettings settings = new EdDSAKeyGenerationSettings();
        public ISettings Settings => settings;

        public UserControl Presentation => new KeyGenerationControl(this);
        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public bool CanExecute
        {
            get => _canExecute;
            set
            {
                if (_canExecute != value)
                {
                    _canExecute = value;
                    OnPropertyChanged(nameof(CanExecute));
                }
            }
        }

        public void Execute()
        {
            CanExecute = true;
            while (isPaused)
            {
                Thread.Sleep(100);
            }
        }
        public void continueExecute()
        {
            isPaused = false;
        }

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void Dispose() { }
        public void Initialize() {
            CanExecute = false;
            isPaused = true;
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() {
            CanExecute = false;
            isPaused = false;
        }
    }
}
