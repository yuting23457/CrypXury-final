using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCertificateVerify
{
    public partial class PKIStandardCertificateVerifyPresentation : UserControl
    {
        public PKIStandardCertificateVerifyPresentation()
        {
            InitializeComponent();
        }

        public void UpdateDisplay(
            string result,
            string subject,
            string issuer,
            string serial,
            string validity,
            string signatureAlgorithm,
            string publicKeyAlgorithm,
            string checklist,
            string revocationMode,
            string revocationResult,
            string revocationStatus,
            string crlEndpoints,
            string ocspEndpoints,
            string caIssuersEndpoints,
            string expectedHostname,
            string matchedName,
            string hostnameSource,
            string hostnameStatus)
        {
            Dispatcher.Invoke(delegate
            {
                ResultText.Text = "Final Result: " + Safe(result);
                SubjectText.Text = "Subject: " + Safe(subject);
                IssuerText.Text = "Issuer: " + Safe(issuer);
                SerialText.Text = "Serial: " + Safe(serial);
                ValidityText.Text = "Validity: " + Safe(validity);
                SignatureText.Text = "Signature Algorithm: " + Safe(signatureAlgorithm);
                PublicKeyText.Text = "Public Key Algorithm: " + Safe(publicKeyAlgorithm);
                ChecklistText.Text = Safe(checklist);
                RevocationModeText.Text = "Mode: " + Safe(revocationMode);
                RevocationResultText.Text = "Result: " + Safe(revocationResult);
                RevocationStatusText.Text = "Status: " + Safe(revocationStatus);
                CrlEndpointsText.Text = Safe(crlEndpoints);
                OcspEndpointsText.Text = Safe(ocspEndpoints);
                CaIssuersEndpointsText.Text = Safe(caIssuersEndpoints);
                ExpectedHostText.Text = "Expected Hostname: " + Safe(expectedHostname);
                MatchedHostText.Text = "Matched: " + Safe(matchedName);
                HostnameSourceText.Text = "Source: " + Safe(hostnameSource);
                HostnameStatusText.Text = "Status: " + Safe(hostnameStatus);
            });
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
