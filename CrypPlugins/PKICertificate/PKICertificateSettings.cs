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
using System.ComponentModel;

namespace CrypTool.Plugins.PKICertificate
{
    public class PKICertificateSettings : ISettings
    {
        private string issuer = "CA Authority";
        private CaAlgorithm caSignatureAlgorithm = CaAlgorithm.RSA_SHA256;
        private HashAlgorithm hashAlgorithm = HashAlgorithm.SHA256;
        private ValidityPreset validity = ValidityPreset.NinetyDays;
        private KeyUsagePreset keyUsage = KeyUsagePreset.DigitalSignature;
        private LifecycleAction lifecycleAction = LifecycleAction.Issue;
        private bool basicConstraintsCa;

        [TaskPane("Issuer (CA)",
            "Certificate Authority name",
            null, 0, false, ControlType.TextBox)]
        public string Issuer
        {
            get => issuer;
            set { issuer = value; OnPropertyChanged("Issuer"); }
        }

        [TaskPane(
            "CA Signature Algorithm",
            "Algorithm used by the CA to sign the certificate",
            null,
            1,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "SHA256withRSA",
                "ECDSA with selected hash"
            })]
        public CaAlgorithm SignatureAlgorithm
        {
            get => caSignatureAlgorithm;
            set
            {
                caSignatureAlgorithm = value;
                OnPropertyChanged("SignatureAlgorithm");
            }
        }

        [TaskPane(
            "Hash Algorithm",
            "Hash algorithm used for CA certificate signature and fingerprint",
            null,
            2,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "SHA256",
                "SHA384",
                "SHA512"
            })]
        public HashAlgorithm Hash
        {
            get => hashAlgorithm;
            set
            {
                hashAlgorithm = value;
                OnPropertyChanged("Hash");
            }
        }

        [TaskPane(
            "Validity",
            "Certificate validity period",
            null,
            3,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "30 Days",
                "90 Days",
                "1 Year",
                "3 Years"
            })]
        public ValidityPreset Validity
        {
            get => validity;
            set
            {
                validity = value;
                OnPropertyChanged("Validity");
            }
        }

        [TaskPane(
            "Key Usage",
            "Educational key usage extension",
            null,
            4,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Digital Signature",
                "Key Encipherment",
                "Digital Signature, Key Encipherment",
                "Certificate Signing"
            })]
        public KeyUsagePreset KeyUsage
        {
            get => keyUsage;
            set
            {
                keyUsage = value;
                OnPropertyChanged("KeyUsage");
            }
        }

        [TaskPane(
            "Lifecycle Action",
            "Issue a new certificate, renew an existing identity, or mark the certificate as revoked",
            null,
            5,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Issue",
                "Renew",
                "Revoke"
            })]
        public LifecycleAction Action
        {
            get => lifecycleAction;
            set
            {
                lifecycleAction = value;
                OnPropertyChanged("Action");
            }
        }

        [TaskPane(
            "Basic Constraints CA",
            "Mark the issued certificate as a CA certificate",
            null,
            6,
            false,
            ControlType.CheckBox)]
        public bool BasicConstraintsCa
        {
            get => basicConstraintsCa;
            set
            {
                basicConstraintsCa = value;
                OnPropertyChanged("BasicConstraintsCa");
            }
        }

        public enum CaAlgorithm
        {
            RSA_SHA256,
            ECDSA_SHA256
        }

        public enum ValidityPreset
        {
            ThirtyDays,
            NinetyDays,
            OneYear,
            ThreeYears
        }

        public enum HashAlgorithm
        {
            SHA256,
            SHA384,
            SHA512
        }

        public enum LifecycleAction
        {
            Issue,
            Renew,
            Revoke
        }

        public enum KeyUsagePreset
        {
            DigitalSignature,
            KeyEncipherment,
            DigitalSignatureAndKeyEncipherment,
            CertificateSigning
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));

        public void Initialize() { }
    }
}
