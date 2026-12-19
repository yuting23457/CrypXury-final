using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIRevokeRequest
{
    public partial class PKIRevokeRequestPresentation : UserControl
    {
        public PKIRevokeRequestPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string status,
            string subject,
            string issuer,
            string serialNumber,
            string reason,
            string requester,
            string requestTime)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = "Request Status: " + Normalize(status);
                StatusText.Foreground = status == "REQUESTED"
                    ? Brushes.Green
                    : status == "CANCELLED" || status == "INVALID REQUEST" || status == "NO CERTIFICATE"
                        ? Brushes.Firebrick
                        : Brushes.DarkSlateGray;
                SubjectText.Text = "Subject: " + Normalize(subject);
                IssuerText.Text = "Issuer: " + Normalize(issuer);
                SerialText.Text = "Serial Number: " + Normalize(serialNumber);
                ReasonText.Text = "Revocation Reason: " + Normalize(reason);
                RequesterText.Text = "Requester: " + Normalize(requester);
                RequestTimeText.Text = "Request Time: " + Normalize(requestTime);
            });
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
