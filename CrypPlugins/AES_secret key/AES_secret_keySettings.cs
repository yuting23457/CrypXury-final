using System;
using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.AES_secret_key
{
    public class AES_secret_keySettings : ISettings
    {
        private string keySizeString = "128";
        private string outputFormat = "BASE64";

        [TaskPane("Key Size", "Select the AES key size in bits (128, 192, or 256).", null, 0, false,
            ControlType.ComboBox, new string[] { "128", "192", "256" })]
        public string KeySizeString
        {
            get => keySizeString;
            set
            {
                if (value != keySizeString)
                {
                    keySizeString = value;
                    OnPropertyChanged(nameof(KeySizeString));
                }
            }
        }

        [TaskPane("Output Format", "Select how to represent the key as a string (Base64 recommended).", null, 1, false,
            ControlType.ComboBox, new string[] { "BASE64", "HEX", "UTF8 (⚠ Not recommended)" })]
        public string OutputFormat
        {
            get => outputFormat;
            set
            {
                if (value != outputFormat)
                {
                    outputFormat = value;
                    OnPropertyChanged(nameof(OutputFormat));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        protected void OnPropertyChanged(string name) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

        public void Initialize() { }
        public void Dispose() { }
    }
}
