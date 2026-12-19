using System;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRLExport
{
    public partial class PKICRLExportPresentation : UserControl
    {
        public PKICRLExportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string issuer,
            string total,
            string outputPath)
        {
            Dispatcher.Invoke(delegate
            {
                StatusText.Text = "Status: " + Safe(status);
                IssuerText.Text = "Issuer: " + Safe(issuer);
                TotalText.Text = "Total Revoked Certificates: " + Safe(total);
                PathText.Text = "Output Path: " + Safe(outputPath);
            });
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
