using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIRevokeRequest
{
    [PluginInfo(
        "PKI Revoke Request",
        "Create a certificate revocation request",
        "PKIRevokeRequest/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIRevokeRequest : ICrypComponent
    {
        private readonly PKIRevokeRequestSettings settings =
            new PKIRevokeRequestSettings();
        private readonly PKIRevokeRequestPresentation presentation =
            new PKIRevokeRequestPresentation();

        private string revokeRequest;
        private string requestStatus;
        private string requestSummary;

        [PropertyInfo(Direction.InputData, "Certificate", "Certificate to request revocation for", true)]
        public string Certificate { get; set; }

        [PropertyInfo(Direction.OutputData, "Revoke Request", "Certificate revocation request for PKICRL", false)]
        public string RevokeRequest
        {
            get { return revokeRequest; }
            private set
            {
                revokeRequest = value;
                OnPropertyChanged("RevokeRequest");
            }
        }

        [PropertyInfo(Direction.OutputData, "Request Status", "Revocation request status", false)]
        public string RequestStatus
        {
            get { return requestStatus; }
            private set
            {
                requestStatus = value;
                OnPropertyChanged("RequestStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Request Summary", "Human-readable revocation request summary", false)]
        public string RequestSummary
        {
            get { return requestSummary; }
            private set
            {
                requestSummary = value;
                OnPropertyChanged("RequestSummary");
            }
        }

        public void Execute()
        {
            RevokeRequest = "";
            RequestStatus = "UNVERIFIED";
            RequestSummary = "";
            presentation.UpdateStatus("Waiting", "-", "-", "-", "-", "-", "-");

            if (string.IsNullOrWhiteSpace(Certificate))
            {
                RequestStatus = "NO CERTIFICATE";
                RequestSummary = "No certificate was provided.";
                presentation.UpdateStatus(RequestStatus, "-", "-", "-", "-", "-", "-");
                return;
            }

            CertificateInfo certificateInfo;
            string parseMessage;
            bool parsed =
                CrypXuryCertificateParser.TryParse(
                    Certificate,
                    out certificateInfo,
                    out parseMessage);

            if (!parsed)
            {
                RequestStatus = "INVALID REQUEST";
                RequestSummary = "Certificate cannot be used for a revoke request." +
                    Environment.NewLine + parseMessage;
                presentation.UpdateStatus(RequestStatus, "-", "-", "-", "-", "-", "-");
                return;
            }

            string requester = ResolveRequester(certificateInfo);
            string reason = FormatRevocationReason(settings.RevocationReason);

            if (settings.RequestAction ==
                PKIRevokeRequestSettings.RevokeRequestAction.CancelRequest)
            {
                RequestStatus = "CANCELLED";
                RequestSummary =
                    "Request Status: CANCELLED" + Environment.NewLine +
                    "Subject: " + Safe(certificateInfo.Subject) + Environment.NewLine +
                    "Issuer: " + Safe(certificateInfo.Issuer) + Environment.NewLine +
                    "Serial Number: " + Safe(certificateInfo.SerialNumber) + Environment.NewLine +
                    "Revocation Reason: " + reason + Environment.NewLine +
                    "Requester: " + requester;
                presentation.UpdateStatus(
                    RequestStatus,
                    certificateInfo.Subject,
                    certificateInfo.Issuer,
                    certificateInfo.SerialNumber,
                    reason,
                    requester,
                    "-");
                return;
            }

            string requestUtc = DateTime.UtcNow.ToString("o");

            RequestStatus = "REQUESTED";
            RevokeRequest = BuildRevokeRequest(
                certificateInfo,
                reason,
                requester,
                requestUtc);
            RequestSummary =
                "Request Status: REQUESTED" + Environment.NewLine +
                "Subject: " + Safe(certificateInfo.Subject) + Environment.NewLine +
                "Issuer: " + Safe(certificateInfo.Issuer) + Environment.NewLine +
                "Serial Number: " + Safe(certificateInfo.SerialNumber) + Environment.NewLine +
                "Revocation Reason: " + reason + Environment.NewLine +
                "Requester: " + requester;

            presentation.UpdateStatus(
                RequestStatus,
                certificateInfo.Subject,
                certificateInfo.Issuer,
                certificateInfo.SerialNumber,
                reason,
                requester,
                requestUtc);
        }

        private string BuildRevokeRequest(
            CertificateInfo certificateInfo,
            string reason,
            string requester,
            string requestUtc)
        {
            return
                "-----BEGIN CRYPXURY CERTIFICATE REVOCATION REQUEST-----\n" +
                "Request Status: REQUESTED\n" +
                "Serial Number: " + Safe(certificateInfo.SerialNumber) + "\n" +
                "Issuer: " + Safe(certificateInfo.Issuer) + "\n" +
                "Subject:\n" +
                Safe(certificateInfo.Subject) + "\n\n" +
                "Revocation Reason: " + reason + "\n" +
                "Requester: " + requester + "\n" +
                "Request UTC: " + requestUtc + "\n" +
                "Additional Message: " + Safe(settings.AdditionalMessage) + "\n" +
                "Certificate Fingerprint: " + Safe(certificateInfo.Fingerprint) + "\n" +
                "-----END CRYPXURY CERTIFICATE REVOCATION REQUEST-----";
        }

        private string ResolveRequester(CertificateInfo certificateInfo)
        {
            if (string.IsNullOrWhiteSpace(settings.Requester) ||
                settings.Requester.Trim().Equals(
                    "Certificate Subject",
                    StringComparison.OrdinalIgnoreCase))
            {
                return Safe(certificateInfo.Subject);
            }

            return settings.Requester.Trim();
        }

        private string FormatRevocationReason(
            PKIRevokeRequestSettings.RevokeReason reason)
        {
            switch (reason)
            {
                case PKIRevokeRequestSettings.RevokeReason.CaCompromise:
                    return "CA Compromise";
                case PKIRevokeRequestSettings.RevokeReason.AffiliationChanged:
                    return "Affiliation Changed";
                case PKIRevokeRequestSettings.RevokeReason.Superseded:
                    return "Superseded";
                case PKIRevokeRequestSettings.RevokeReason.CessationOfOperation:
                    return "Cessation Of Operation";
                case PKIRevokeRequestSettings.RevokeReason.PrivilegeWithdrawn:
                    return "Privilege Withdrawn";
                case PKIRevokeRequestSettings.RevokeReason.Unspecified:
                    return "Unspecified";
                default:
                    return "Key Compromise";
            }
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
        }

        public ISettings Settings { get { return settings; } }
        public UserControl Presentation { get { return presentation; } }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
