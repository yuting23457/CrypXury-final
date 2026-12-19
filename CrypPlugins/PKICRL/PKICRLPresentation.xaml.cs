using System;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICRL
{
    public partial class PKICRLPresentation : UserControl
    {
        public PKICRLPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string issuer,
            string lastUpdateUtc,
            int totalRevokedCertificates,
            string revokedList)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = "Status: " + Safe(status);
                IssuerText.Text = "Issuer: " + Safe(issuer);
                LastUpdateText.Text = "Last Update: " + Safe(lastUpdateUtc);
                TotalText.Text = "Total Revoked Certificates: " + totalRevokedCertificates;
                RevokedListText.Text = Safe(revokedList);
            });
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
