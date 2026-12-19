using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13ServerAuthentication
{
    public class TLS13ServerAuthenticationSettings : ISettings
    {
        private TLS13SignatureScheme signatureScheme =
            TLS13SignatureScheme.EcdsaSecp256r1Sha256;

        [TaskPane("Signature Scheme",
            "Signature scheme selected for the server CertificateVerify message. ClientHello must offer it and the certificate key must match its curve.",
            null, 0, false, ControlType.ComboBox,
            new string[]
            {
                "ecdsa_secp256r1_sha256",
                "ecdsa_secp384r1_sha384"
            })]
        public TLS13SignatureScheme SignatureScheme
        {
            get { return signatureScheme; }
            set
            {
                signatureScheme = value;
                OnPropertyChanged("SignatureScheme");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
        }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
