using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKICertificateImport
{
    public partial class PKICertificateImportPresentation : UserControl
    {
        public PKICertificateImportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string subject,
            string issuer,
            string serialNumber,
            string lifecycleStatus,
            string importPath,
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
                LifecycleText.Text = "Lifecycle Status: " + Normalize(lifecycleStatus);
                ImportPathText.Text = "Import Path: " + Normalize(importPath);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
