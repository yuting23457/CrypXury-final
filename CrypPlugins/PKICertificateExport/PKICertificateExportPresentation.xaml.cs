using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKICertificateExport
{
    public partial class PKICertificateExportPresentation : UserControl
    {
        public PKICertificateExportPresentation()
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
                StatusText.Text = "Status: " + status;
                StatusText.Foreground = status == "Success"
                    ? Brushes.Green
                    : status == "Failed" ? Brushes.Firebrick : Brushes.DarkSlateGray;
                SubjectText.Text = "Subject: " + Normalize(subject);
                IssuerText.Text = "Issuer: " + Normalize(issuer);
                SerialText.Text = "Serial Number: " + Normalize(serialNumber);
                FormatText.Text = "Format: " + Normalize(format);
                OutputPathText.Text = "Output Path: " + Normalize(outputPath);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
