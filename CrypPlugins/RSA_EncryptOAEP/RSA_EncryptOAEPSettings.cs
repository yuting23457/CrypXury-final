using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.IO;

namespace CrypTool.Plugins.RSA_EncryptOAEP
{
    public class RSAEncryptOAEPSettings : ISettings
    {
        private string publicKeyFilePath = string.Empty;
        private string publicKeyPem = string.Empty;

        #region Properties

        [TaskPane("PublicKeyFilePathCaption", "PublicKeyFilePathTooltip", null, 1, false, ControlType.TextBox)]
        public string PublicKeyFilePath
        {
            get => publicKeyFilePath;
            set
            {
                if (publicKeyFilePath != value)
                {
                    publicKeyFilePath = value;
                    LoadPublicKeyFromFile(publicKeyFilePath);
                    OnPropertyChanged("PublicKeyFilePath");
                }
            }
        }

        [Browsable(false)]
        public string PublicKeyPem
        {
            get => publicKeyPem;
            private set
            {
                if (publicKeyPem != value)
                {
                    publicKeyPem = value;
                    OnPropertyChanged("PublicKeyPem");
                }
            }
        }

        #endregion

        #region ISettings Members

        public void Initialize() { }

        public event PropertyChangedEventHandler PropertyChanged;

        #endregion

        #region Private Methods

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        private void LoadPublicKeyFromFile(string path)
        {
            if (File.Exists(path))
            {
                PublicKeyPem = File.ReadAllText(path);
            }
        }

        #endregion

        #region Optional: File Picker Button

        [TaskPane("SelectPublicKeyCaption", "SelectPublicKeyTooltip", null, 2, false, ControlType.Button)]
        public void SelectPublicKeyFile()
        {
            Microsoft.Win32.OpenFileDialog dlg = new Microsoft.Win32.OpenFileDialog();
            dlg.Filter = "PEM files (*.pem)|*.pem|All files (*.*)|*.*";
            if (dlg.ShowDialog() == true)
            {
                PublicKeyFilePath = dlg.FileName;
            }
        }

        #endregion
    }
}
