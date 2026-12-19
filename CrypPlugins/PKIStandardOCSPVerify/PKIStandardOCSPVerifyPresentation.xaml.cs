using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardOCSPVerify
{
    public partial class PKIStandardOCSPVerifyPresentation : UserControl
    {
        public PKIStandardOCSPVerifyPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string result,
            string certificateSerial,
            string responder,
            string responderType,
            string signatureStatus,
            string thisUpdate,
            string nextUpdate,
            string certificateStatus,
            string revocationTime,
            string revocationReason,
            string checklist)
        {
            Dispatcher.Invoke(delegate
            {
                ResultText.Text = "Result: " + Normalize(result);
                ResultText.Foreground = GetResultBrush(result);
                CertificateSerialText.Text = Normalize(certificateSerial);
                ResponderText.Text = Normalize(responder);
                ResponderTypeText.Text = Normalize(responderType);
                SignatureStatusText.Text = Normalize(signatureStatus);
                SignatureStatusText.Foreground = GetSignatureBrush(signatureStatus);
                ThisUpdateText.Text = Normalize(thisUpdate);
                NextUpdateText.Text = Normalize(nextUpdate);
                CertificateStatusText.Text = Normalize(certificateStatus);
                CertificateStatusText.Foreground = GetResultBrush(certificateStatus);
                RevocationTimeText.Text = Normalize(revocationTime);
                RevocationReasonText.Text = Normalize(revocationReason);
                ChecklistText.Text = Normalize(checklist);
            });
        }

        private Brush GetResultBrush(string value)
        {
            if ("GOOD".Equals(value))
            {
                return Brushes.Green;
            }

            if ("REVOKED".Equals(value) ||
                "INVALID RESPONSE".Equals(value))
            {
                return Brushes.Firebrick;
            }

            return Brushes.DarkOrange;
        }

        private Brush GetSignatureBrush(string value)
        {
            if ("PASS".Equals(value))
            {
                return Brushes.Green;
            }

            if ("FAIL".Equals(value))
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
