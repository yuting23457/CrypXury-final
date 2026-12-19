using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIStandardOCSPClient
{
    public partial class PKIStandardOCSPClientPresentation : UserControl
    {
        public PKIStandardOCSPClientPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(
            string networkStatus,
            string responderUrl,
            string method,
            string requestSize,
            string httpStatus,
            string contentType,
            string responseSize,
            string ocspResponseState)
        {
            Dispatcher.Invoke(delegate
            {
                NetworkStatusText.Text = "Status: " + Normalize(networkStatus);
                NetworkStatusText.Foreground = GetStatusBrush(networkStatus);
                ResponderText.Text = "Responder: " + Normalize(responderUrl);
                MethodText.Text = "Method: " + Normalize(method);
                RequestSizeText.Text = "Request Size: " + Normalize(requestSize);
                HttpStatusText.Text = Normalize(httpStatus);
                ContentTypeText.Text = Normalize(contentType);
                ResponseSizeText.Text = Normalize(responseSize);
                OcspResponseText.Text = Normalize(ocspResponseState);
            });
        }

        private Brush GetStatusBrush(string status)
        {
            if ("SUCCESS".Equals(status))
            {
                return Brushes.Green;
            }

            if ("NOT STARTED".Equals(status))
            {
                return Brushes.DarkSlateGray;
            }

            if ("CANCELLED".Equals(status) ||
                "TIMEOUT".Equals(status))
            {
                return Brushes.DarkOrange;
            }

            return Brushes.Firebrick;
        }

        private string Normalize(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value;
        }
    }
}
