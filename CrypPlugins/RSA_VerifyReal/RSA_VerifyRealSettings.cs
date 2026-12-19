using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.RSA_VerifyReal
{
    public class RSAVerifyRealSettings : ISettings
    {
        private string selectedHash = "SHA-256";
        private string paddingMode = "PKCS#1 v1.5";

        [TaskPane("Hash Algorithm", "Select the hash algorithm used in RSA verification", null, 1, false, ControlType.ComboBox, new string[] { "SHA-1", "SHA-256", "SHA-512" })]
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

        [TaskPane("Padding Mode", "Select padding scheme", null, 2, false, ControlType.ComboBox, new string[] { "PKCS#1 v1.5", "PSS(PKCS#1 v2.2)" })]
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

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void Initialize() { }

        public void Dispose() { }
    }
}
