using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKICAKeyGenerator
{
    public class PKICAKeyGeneratorSettings : ISettings
    {
        private string issuer = "CA Authority";
        private CaAlgorithm algorithm = CaAlgorithm.RSA;
        private RsaKeySize keySize = RsaKeySize.RSA2048;

        [TaskPane("Issuer (CA)", "Certificate Authority name", null, 0, false, ControlType.TextBox)]
        public string Issuer
        {
            get => issuer;
            set { issuer = value; OnPropertyChanged("Issuer"); }
        }

        [TaskPane("CA Algorithm", "CA key algorithm", null, 1, false, ControlType.ComboBox, new[] { "RSA", "ECDSA" })]
        public CaAlgorithm Algorithm
        {
            get => algorithm;
            set { algorithm = value; OnPropertyChanged("Algorithm"); }
        }

        [TaskPane("RSA Key Size", "RSA key size for CA key generation", null, 2, false, ControlType.ComboBox, new[] { "2048", "3072", "4096" })]
        public RsaKeySize KeySize
        {
            get => keySize;
            set
            {
                keySize = value;
                OnPropertyChanged("KeySize");
            }
        }

        public enum CaAlgorithm
        {
            RSA,
            ECDSA
        }

        public enum RsaKeySize
        {
            RSA2048,
            RSA3072,
            RSA4096
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize() { }
    }
}
