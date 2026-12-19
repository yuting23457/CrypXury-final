using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardCRLImport
{
    public partial class PKIStandardCRLImportPresentation : UserControl
    {
        public PKIStandardCRLImportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string format,
            string issuer,
            string thisUpdate,
            string nextUpdate,
            string crlNumber,
            string signatureAlgorithm,
            string revokedCount,
            string entries)
        {
            Dispatcher.Invoke(delegate
            {
                StatusText.Text = "Status: " + Normalize(status);
                StatusText.Foreground = status == "Success"
                    ? Brushes.Green
                    : status == "Importing" ? Brushes.DarkSlateGray : Brushes.Firebrick;
                FormatText.Text = "Format: " + Normalize(format);
                IssuerText.Text = "Issuer: " + Normalize(issuer);
                ThisUpdateText.Text = "This Update: " + Normalize(thisUpdate);
                NextUpdateText.Text = "Next Update: " + Normalize(nextUpdate);
                CrlNumberText.Text = "CRL Number: " + Normalize(crlNumber);
                SignatureText.Text = "Signature Algorithm: " + Normalize(signatureAlgorithm);
                RevokedCountText.Text = "Revoked Certificates: " + Normalize(revokedCount);
                EntriesText.Text = Normalize(entries);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
