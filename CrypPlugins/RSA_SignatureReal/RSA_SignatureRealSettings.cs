using System;
using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.RSASignatureReal
{
    public class RSASignatureRealSettings : ISettings
    {
        public event PropertyChangedEventHandler PropertyChanged;

        private string selectedHash = "SHA-256";
        private string paddingMode = "PSS";

        [TaskPane("Hash Algorithm", "Select the hash algorithm used for signing", null, 1, false, ControlType.ComboBox, new string[] { "SHA-1", "SHA-256", "SHA-512" })]
        public string SelectedHash
        {
            get => selectedHash;
            set
            {
                if (selectedHash != value)
                {
                    selectedHash = value;
                    OnPropertyChanged(nameof(SelectedHash));
                }
            }
        }

        [TaskPane("Padding Mode", "Select the padding mode (PKCS#1 v1.5 or PSS)", null, 2, false, ControlType.ComboBox, new string[] { "PKCS#1 v1.5", "PSS" })]
        public string PaddingMode
        {
            get => paddingMode;
            set
            {
                if (paddingMode != value)
                {
                    paddingMode = value;
                    OnPropertyChanged(nameof(PaddingMode));
                }
            }
        }

        public void Initialize() { }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
