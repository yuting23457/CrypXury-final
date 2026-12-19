using System;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRLImport
{
    public partial class PKICRLImportPresentation : UserControl
    {
        public PKICRLImportPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string issuer,
            string lastUpdateUtc,
            string total,
            string listText)
        {
            Dispatcher.Invoke(delegate
            {
                StatusText.Text = "Status: " + Safe(status);
                IssuerText.Text = "Issuer: " + Safe(issuer);
                LastUpdateText.Text = "Last Update: " + Safe(lastUpdateUtc);
                TotalText.Text = "Total Revoked Certificates: " + Safe(total);
                ListText.Text = Safe(listText);
            });
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
