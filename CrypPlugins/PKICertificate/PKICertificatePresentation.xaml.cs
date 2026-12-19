using System.Windows.Controls;

namespace CrypTool.Plugins.PKICertificate
{
    public partial class PKICertificatePresentation : UserControl
    {
        public PKICertificatePresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(string status, string fingerprint, string serial)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = "Status: " + status;
                SerialText.Text = "Serial: " + serial;
                FingerprintText.Text = "Fingerprint: " + fingerprint;
            });
        }
    }
}
