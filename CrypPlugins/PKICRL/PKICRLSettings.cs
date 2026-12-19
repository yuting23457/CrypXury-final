using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKICRL
{
    public class PKICRLSettings : ISettings
    {
        private string issuer = "CA Authority";
        private RevocationReason reason = RevocationReason.KeyCompromise;

        [TaskPane("Issuer", "CRL issuer", null, 0, false, ControlType.TextBox)]
        public string Issuer
        {
            get => issuer;
            set { issuer = value; OnPropertyChanged("Issuer"); }
        }

        [TaskPane("Revocation Reason", "Reason for revocation", null, 1, false, ControlType.ComboBox, new[] { "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded", "Cessation Of Operation" })]
        public RevocationReason Reason
        {
            get => reason;
            set { reason = value; OnPropertyChanged("Reason"); }
        }

        public enum RevocationReason
        {
            KeyCompromise,
            CaCompromise,
            AffiliationChanged,
            Superseded,
            CessationOfOperation
        }

        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        public void Initialize() { }
    }
}
