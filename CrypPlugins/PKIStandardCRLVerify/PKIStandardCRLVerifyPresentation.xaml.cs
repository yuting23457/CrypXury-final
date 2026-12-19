using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardCRLVerify
{
    public partial class PKIStandardCRLVerifyPresentation : UserControl
    {
        public PKIStandardCRLVerifyPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string result,
            string certificateSerial,
            string crlIssuer,
            string thisUpdate,
            string nextUpdate,
            string crlNumber,
            string signatureAlgorithm,
            string crlSignatureStatus,
            string revocationStatus,
            string revocationDate,
            string revocationReason,
            string checklist)
        {
            Dispatcher.Invoke(delegate
            {
                ResultText.Text = "Result: " + Normalize(result);
                ResultText.Foreground = GetResultBrush(result);
                CertificateSerialText.Text = "Certificate Serial: " + Normalize(certificateSerial);
                CrlIssuerText.Text = "CRL Issuer: " + Normalize(crlIssuer);
                ThisUpdateText.Text = "This Update: " + Normalize(thisUpdate);
                NextUpdateText.Text = "Next Update: " + Normalize(nextUpdate);
                CrlNumberText.Text = "CRL Number: " + Normalize(crlNumber);
                SignatureAlgorithmText.Text = "Signature Algorithm: " + Normalize(signatureAlgorithm);
                SignatureStatusText.Text = "CRL Signature Status: " + Normalize(crlSignatureStatus);
                RevocationStatusText.Text = "Certificate Revocation Status: " + Normalize(revocationStatus);
                RevocationDateText.Text = "Revocation Date: " + Normalize(revocationDate);
                RevocationReasonText.Text = "Revocation Reason: " + Normalize(revocationReason);
                ChecklistText.Text = Normalize(checklist);
            });
        }

        private Brush GetResultBrush(string result)
        {
            if ("GOOD".Equals(result))
            {
                return Brushes.Green;
            }

            if ("REVOKED".Equals(result) || "INVALID CRL".Equals(result))
            {
                return Brushes.Firebrick;
            }

            return Brushes.DarkSlateGray;
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
