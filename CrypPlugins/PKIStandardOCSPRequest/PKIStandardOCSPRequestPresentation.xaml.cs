using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardOCSPRequest
{
    public partial class PKIStandardOCSPRequestPresentation : UserControl
    {
        public PKIStandardOCSPRequestPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string certificateSubject,
            string issuerSubject,
            string responderUrl,
            string serialNumber,
            string hashAlgorithm,
            string issuerNameHash,
            string issuerKeyHash,
            string requestDerSize)
        {
            Dispatcher.Invoke(delegate
            {
                StatusText.Text = "Status: " + Normalize(status);
                StatusText.Foreground = GetStatusBrush(status);
                CertificateText.Text = "Certificate: " + Normalize(certificateSubject);
                IssuerText.Text = "Issuer: " + Normalize(issuerSubject);
                ResponderUrlText.Text = "Responder URL: " + Normalize(responderUrl);
                SerialText.Text = "Certificate Serial: " + Normalize(serialNumber);
                HashAlgorithmText.Text = Normalize(hashAlgorithm);
                IssuerNameHashText.Text = Normalize(issuerNameHash);
                IssuerKeyHashText.Text = Normalize(issuerKeyHash);
                RequestDerSizeText.Text = Normalize(requestDerSize);
            });
        }

        private Brush GetStatusBrush(string status)
        {
            if ("SUCCESS".Equals(status))
            {
                return Brushes.Green;
            }

            if ("OCSP URL NOT FOUND".Equals(status))
            {
                return Brushes.DarkOrange;
            }

            if ("UNVERIFIED".Equals(status))
            {
                return Brushes.DarkSlateGray;
            }

            return Brushes.Firebrick;
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
