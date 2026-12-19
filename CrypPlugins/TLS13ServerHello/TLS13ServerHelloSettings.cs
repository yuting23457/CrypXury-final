using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13ServerHello
{
    public class TLS13ServerHelloSettings : ISettings
    {
        private TLS13NamedGroup namedGroup = TLS13NamedGroup.Secp256r1;
        private TLS13CipherSuite cipherSuite =
            TLS13CipherSuite.TlsAes128GcmSha256;

        [TaskPane("ECDHE Named Group",
            "Named group selected by the server. The ClientHello must contain a compatible key_share; HelloRetryRequest is not supported.",
            null, 0, false, ControlType.ComboBox,
            new string[]
            {
                "secp256r1 (P-256)",
                "secp384r1 (P-384)"
            })]
        public TLS13NamedGroup NamedGroup
        {
            get { return namedGroup; }
            set
            {
                namedGroup = value;
                OnPropertyChanged("NamedGroup");
            }
        }

        [TaskPane("Cipher Suite",
            "TLS 1.3 cipher suite selected by the server. ClientHello must offer it.",
            null, 1, false, ControlType.ComboBox,
            new string[]
            {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384"
            })]
        public TLS13CipherSuite CipherSuite
        {
            get { return cipherSuite; }
            set
            {
                cipherSuite = value;
                OnPropertyChanged("CipherSuite");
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
