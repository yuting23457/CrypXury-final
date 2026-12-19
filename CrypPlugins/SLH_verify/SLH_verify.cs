
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Linq;
using System.Windows.Controls;

namespace CrypTool.Plugins.SLH_verify
{
    [Author("ACS", "edu", "ntcu", "")]
    [PluginInfo("SLH_verify",
        "Simulate the verification process of an SLH-DSA signature using message, signature, and public key.",
        "SLH_verify/userdoc.xml",
        new[] { "SLH_verify/Images/slhverify.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class SLH_verify : ICrypComponent
    {
        #region Private Variables

        private readonly SLH_verifySettings _settings = new SLH_verifySettings();

        private string _message;
        private string _signature;
        private string _publicKey;
        private string _verifyResult;

        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "Original message", true)]
        public string Message
        {
            get => _message;
            set
            {
                if (_message != value)
                {
                    _message = value;
                    OnPropertyChanged(nameof(Message));
                }
            }
        }

        [PropertyInfo(Direction.InputData, "Signature", "Signature to verify", true)]
        public string Signature
        {
            get => _signature;
            set
            {
                if (_signature != value)
                {
                    _signature = value;
                    OnPropertyChanged(nameof(Signature));
                }
            }
        }

        [PropertyInfo(Direction.InputData, "Public Key", "SLH-DSA public key", true)]
        public string PublicKey
        {
            get => _publicKey;
            set
            {
                if (_publicKey != value)
                {
                    _publicKey = value;
                    OnPropertyChanged(nameof(PublicKey));
                }
            }
        }

        [PropertyInfo(Direction.OutputData, "Verification Result", "Result", false)]
        public string VerifyResult
        {
            get => _verifyResult;
            set
            {
                _verifyResult = value;
                OnPropertyChanged(nameof(VerifyResult));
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
                if (string.IsNullOrWhiteSpace(Message) ||
                    string.IsNullOrWhiteSpace(Signature) ||
                    string.IsNullOrWhiteSpace(PublicKey))
                {
                    VerifyResult = "Signature INVALID";
                }
                else
                {
                    bool ok = Signature.StartsWith("SLH-DSA", StringComparison.OrdinalIgnoreCase);

                    if (_settings.StrictMode)
                    {
                        ok = ok && PublicKey.StartsWith("SLH-DSA", StringComparison.OrdinalIgnoreCase);
                    }

                    // 檢查 Hash Mode
                    string expectedHash = _settings.HashModeIndex == 1 ? "SHAKE" : "SHA2";
                    ok = ok && Signature.ToUpper().Contains(expectedHash.ToUpper());

                    // 檢查 Security Level
                    string expectedLevel = "128";
                    switch (_settings.SecurityLevelIndex)
                    {
                        case 1:
                            expectedLevel = "192";
                            break;
                        case 2:
                            expectedLevel = "256";
                            break;
                    }

                    ok = ok && PublicKey.ToUpper().Contains($"-{expectedLevel}-".ToUpper());

                    VerifyResult = ok ? "Signature VALID" : "Signature INVALID";
                }

                GuiLogMessage($"Result: {VerifyResult}", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                VerifyResult = "Signature INVALID";
                GuiLogMessage(ex.Message, NotificationLevel.Error);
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