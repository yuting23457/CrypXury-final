using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardCertificateExport
{
    public partial class PKIStandardCertificateExportPresentation : UserControl
    {
        public PKIStandardCertificateExportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string subject,
            string issuer,
            string serialNumber,
            string format,
            string outputPath,
            string detail)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = "Status: " + Normalize(status);
                StatusText.Foreground = status == "Success"
                    ? Brushes.Green
                    : status == "Exporting" ? Brushes.DarkSlateGray : Brushes.Firebrick;
                FormatText.Text = "Format: " + Normalize(format);
                SubjectText.Text = "Subject: " + Normalize(subject);
                IssuerText.Text = "Issuer: " + Normalize(issuer);
                SerialText.Text = "Serial Number: " + Normalize(serialNumber);
                OutputPathText.Text = "Output Path: " + Normalize(outputPath);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
