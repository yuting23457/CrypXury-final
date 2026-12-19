using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardCertificateVerify
{
    public class PKIStandardCertificateVerifySettings : ISettings
    {
        private StandardRevocationMode revocationMode = StandardRevocationMode.NoCheck;
        private StandardExpectedUsage expectedUsage = StandardExpectedUsage.Any;
        private StandardExpectedEku expectedEku = StandardExpectedEku.Any;
        private bool showChainDetails = true;
        private bool showExtensions = true;

        [TaskPane("Revocation Mode", "Select how Windows X509Chain checks revocation information.", null, 0, false, ControlType.ComboBox, new[] { "No Check", "Offline", "Online" })]
        public StandardRevocationMode RevocationMode
        {
            get { return revocationMode; }
            set
            {
                revocationMode = value;
                OnPropertyChanged("RevocationMode");
            }
        }

        [TaskPane("Expected Usage", "Optional Key Usage requirement for the certificate.", null, 1, false, ControlType.ComboBox, new[] { "Any", "Digital Signature", "Key Encipherment" })]
        public StandardExpectedUsage ExpectedUsage
        {
            get { return expectedUsage; }
            set
            {
                expectedUsage = value;
                OnPropertyChanged("ExpectedUsage");
            }
        }

        [TaskPane("Expected EKU", "Optional Extended Key Usage requirement for the certificate.", null, 2, false, ControlType.ComboBox, new[] { "Any", "Server Authentication", "Client Authentication", "Code Signing", "Email Protection" })]
        public StandardExpectedEku ExpectedEKU
        {
            get { return expectedEku; }
            set
            {
                expectedEku = value;
                OnPropertyChanged("ExpectedEKU");
            }
        }

        [TaskPane("Show Chain Details", "Include every chain element in the Chain Summary output.", null, 3, false, ControlType.CheckBox)]
        public bool ShowChainDetails
        {
            get { return showChainDetails; }
            set
            {
                showChainDetails = value;
                OnPropertyChanged("ShowChainDetails");
            }
        }

        [TaskPane("Show Extensions", "Include selected X.509 extension details in the output.", null, 4, false, ControlType.CheckBox)]
        public bool ShowExtensions
        {
            get { return showExtensions; }
            set
            {
                showExtensions = value;
                OnPropertyChanged("ShowExtensions");
            }
        }

        public enum StandardRevocationMode
        {
            NoCheck,
            Offline,
            Online
        }

        public enum StandardExpectedUsage
        {
            Any,
            DigitalSignature,
            KeyEncipherment
        }

        public enum StandardExpectedEku
        {
            Any,
            ServerAuthentication,
            ClientAuthentication,
            CodeSigning,
            EmailProtection
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
