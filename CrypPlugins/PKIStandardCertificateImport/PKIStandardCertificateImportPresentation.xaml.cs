using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardCertificateImport
{
    public partial class PKIStandardCertificateImportPresentation : UserControl
    {
        public PKIStandardCertificateImportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string format,
            string subject,
            string issuer,
            string serialNumber,
            string validity,
            string signatureAlgorithm,
            string publicKeyAlgorithm)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = "Status: " + Normalize(status);
                StatusText.Foreground = status == "Success"
                    ? Brushes.Green
                    : status == "Importing" ? Brushes.DarkSlateGray : Brushes.Firebrick;
                FormatText.Text = "Format: " + Normalize(format);
                SubjectText.Text = "Subject: " + Normalize(subject);
                IssuerText.Text = "Issuer: " + Normalize(issuer);
                SerialText.Text = "Serial Number: " + Normalize(serialNumber);
                ValidityText.Text = "Validity: " + Normalize(validity);
                SignatureText.Text = "Signature Algorithm: " + Normalize(signatureAlgorithm);
                PublicKeyText.Text = "Public Key Algorithm: " + Normalize(publicKeyAlgorithm);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
