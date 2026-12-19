using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardOCSPRequest
{
    public class PKIStandardOCSPRequestSettings : ISettings
    {
        private bool showCertificateIdDetails = true;

        [TaskPane(
            "Show Certificate ID Details",
            "Show issuer name hash and issuer key hash details in the presentation.",
            null,
            1,
            false,
            ControlType.CheckBox)]
        public bool ShowCertificateIdDetails
        {
            get { return showCertificateIdDetails; }
            set
            {
                if (showCertificateIdDetails != value)
                {
                    showCertificateIdDetails = value;
                    OnPropertyChanged("ShowCertificateIdDetails");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
        }

        private void OnPropertyChanged(string propertyName)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(propertyName));
            }
        }
    }
}
