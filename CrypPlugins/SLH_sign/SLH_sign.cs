
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.SLH_sign
{
    [Author("ACS", "edu", "ntcu", "")]
    [PluginInfo("SLH_sign",
        "Simulate the signing process of SLH-DSA using an input message.",
        "SLH_sign/userdoc.xml",
        new[] { "SLH_sign/Images/slhsign.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class SLH_sign : ICrypComponent
    {
        #region Private Variables

        private readonly SLH_signSettings _settings = new SLH_signSettings();

        private string _message;
        private string _signature;
        private string _parameters;

        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Message", "Message to sign", true)]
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

        [PropertyInfo(Direction.OutputData, "Signature", "Generated simulated SLH-DSA signature", false)]
        public string Signature
        {
            get => _signature;
            private set
            {
                _signature = value;
                OnPropertyChanged(nameof(Signature));
            }
        }

        [PropertyInfo(Direction.OutputData, "Parameters", "Selected parameters for AI explanation", false)]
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
                if (string.IsNullOrWhiteSpace(Message))
                {
                    GuiLogMessage("Message is empty.", NotificationLevel.Warning);
                    Signature = string.Empty;
                }
                else
                {
                    string prefix = _settings.UseDetailedFormat ? "SLH-DSA-SIGN" : "SLH-DSA";
                    string hashText = _settings.HashModeIndex == 1 ? "SHAKE" : "SHA2";
                    string fakeHash = Math.Abs(Message.GetHashCode()).ToString("X");

                    Parameters =
                    $@"Signing Parameters:
                    Hash Mode: {hashText}";

                    Signature = $"{prefix}-{hashText}({Message})[{fakeHash}]";
                    SignatureHex = $"SIG-{fakeHash}{fakeHash}{fakeHash}";

                    GuiLogMessage($"Generated signature: {Signature}", NotificationLevel.Info);                                      
                }

               

                
            }
            catch (Exception ex)
            {
                Signature = string.Empty;

                SignatureHex = string.Empty;
                Parameters = string.Empty;

                GuiLogMessage($"Execution failed: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }

        private string _signatureHex;

        [PropertyInfo(Direction.OutputData, "Signature (Hex)", "Simulated raw signature", false)]
        public string SignatureHex
        {
            get => _signatureHex;
            private set
            {
                _signatureHex = value;
                OnPropertyChanged(nameof(SignatureHex));
            }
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