using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardCRLVerify
{
    public class PKIStandardCRLVerifySettings : ISettings
    {
        private bool requireIssuerCaCertificate = true;
        private bool showTechnicalDetails = true;

        [TaskPane("Require Issuer CA Certificate", "Require an issuer CA certificate before returning GOOD or REVOKED", null, 0, false, ControlType.CheckBox)]
        public bool RequireIssuerCaCertificate
        {
            get { return requireIssuerCaCertificate; }
            set
            {
                requireIssuerCaCertificate = value;
                OnPropertyChanged("RequireIssuerCaCertificate");
            }
        }

        [TaskPane("Show Technical Details", "Include issuer, validity, signature, and serial lookup details in the output", null, 1, false, ControlType.CheckBox)]
        public bool ShowTechnicalDetails
        {
            get { return showTechnicalDetails; }
            set
            {
                showTechnicalDetails = value;
                OnPropertyChanged("ShowTechnicalDetails");
            }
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
