using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIRevokeRequest
{
    public class PKIRevokeRequestSettings : ISettings
    {
        private RevokeRequestAction requestAction =
            RevokeRequestAction.RequestRevocation;
        private RevokeReason revocationReason =
            RevokeReason.KeyCompromise;
        private string requester = "Certificate Subject";
        private string additionalMessage = "";

        [TaskPane("Request Action", "Choose whether to create or cancel a revocation request", null, 0, false, ControlType.ComboBox, new[] { "Request Revocation", "Cancel Request" })]
        public RevokeRequestAction RequestAction
        {
            get { return requestAction; }
            set
            {
                requestAction = value;
                OnPropertyChanged("RequestAction");
            }
        }

        [TaskPane("Revocation Reason", "Reason that explains why revocation is requested", null, 1, false, ControlType.ComboBox, new[] { "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded", "Cessation Of Operation", "Privilege Withdrawn", "Unspecified" })]
        public RevokeReason RevocationReason
        {
            get { return revocationReason; }
            set
            {
                revocationReason = value;
                OnPropertyChanged("RevocationReason");
            }
        }

        [TaskPane("Requester", "Requester name. Use Certificate Subject to copy the certificate subject.", null, 2, false, ControlType.TextBox)]
        public string Requester
        {
            get { return requester; }
            set
            {
                requester = value;
                OnPropertyChanged("Requester");
            }
        }

        [TaskPane("Additional Message", "Optional explanatory note for the revocation request", null, 3, false, ControlType.TextBox)]
        public string AdditionalMessage
        {
            get { return additionalMessage; }
            set
            {
                additionalMessage = value;
                OnPropertyChanged("AdditionalMessage");
            }
        }

        public enum RevokeRequestAction
        {
            RequestRevocation,
            CancelRequest
        }

        public enum RevokeReason
        {
            KeyCompromise,
            CaCompromise,
            AffiliationChanged,
            Superseded,
            CessationOfOperation,
            PrivilegeWithdrawn,
            Unspecified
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
