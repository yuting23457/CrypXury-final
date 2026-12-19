using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.AsconKeyGenerator
{
    public enum OutputFormat
    {
        Hex,
        Base64
    }

    public class AsconKeyGeneratorSettings : ISettings
    {
        private OutputFormat outputFormat = OutputFormat.Hex;

        [TaskPane("Output Format", "Choose output encoding for key and nonce", null, 1, false,
            ControlType.ComboBox, new string[] { "Hex", "Base64" })]
        public OutputFormat OutputFormat
        {
            get => outputFormat;
            set
            {
                if (outputFormat != value)
                {
                    outputFormat = value;
                    OnPropertyChanged(nameof(OutputFormat));
                }
            }
        }

        public void Initialize() { }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }
    }
}
