using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.RSA_DecryptOAEP
{
    public class RSADecryptOAEPSettings : ISettings
    {
        #region Properties

        // 可選：選擇 Hash 演算法，目前插件固定用 SHA-256
        // 如果未來想改成可選，可用 Enum
        private string hashAlgorithm = "SHA-256";

        [TaskPane("HashAlgorithmCaption", "HashAlgorithmTooltip", null, 1, false, ControlType.ComboBox,
            new string[] { "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512" })]
        public string HashAlgorithm
        {
            get => hashAlgorithm;
            set
            {
                if (hashAlgorithm != value)
                {
                    hashAlgorithm = value;
                    OnPropertyChanged("HashAlgorithm");
                }
            }
        }

        #endregion

        #region ISettings Members

        public void Initialize() { }

        public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        #endregion
    }
}
