/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13ClientHello
{
    public class TLS13ClientHelloSettings : ISettings
    {
        private string serverName = "";
        private TLS13NamedGroup namedGroup = TLS13NamedGroup.Secp256r1;
        private TLS13CipherSuite cipherSuite =
            TLS13CipherSuite.TlsAes128GcmSha256;
        private TLS13SignatureScheme signatureScheme =
            TLS13SignatureScheme.EcdsaSecp256r1Sha256;

        [TaskPane("Server Name (SNI)",
            "Optional host_name value for the TLS server_name extension. Leave empty to omit SNI.",
            null, 0, false, ControlType.TextBox)]
        public string ServerName
        {
            get { return serverName; }
            set
            {
                serverName = value ?? "";
                OnPropertyChanged("ServerName");
            }
        }

        [TaskPane("ECDHE Named Group",
            "Named group used for supported_groups and the ClientHello key_share.",
            null, 1, false, ControlType.ComboBox,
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
            "TLS 1.3 cipher suite offered by ClientHello.",
            null, 2, false, ControlType.ComboBox,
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

        [TaskPane("Signature Scheme",
            "Server CertificateVerify signature scheme advertised by ClientHello.",
            null, 3, false, ControlType.ComboBox,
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
