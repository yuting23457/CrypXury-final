using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.KerberosReplaySimulator
{
    public class KerberosReplaySimulatorSettings : ISettings
    {
        private int authenticatorTimeWindow = 300;

        [TaskPane(
            "Authenticator Time Window (seconds)",
            "Maximum allowed time difference in the teaching simulation",
            null,
            1,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            86400)]
        public int AuthenticatorTimeWindow
        {
            get
            {
                return authenticatorTimeWindow;
            }
            set
            {
                if (authenticatorTimeWindow != value)
                {
                    authenticatorTimeWindow = value;
                    OnPropertyChanged("AuthenticatorTimeWindow");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                propertyName);
        }

        public void Initialize()
        {
        }
    }
}