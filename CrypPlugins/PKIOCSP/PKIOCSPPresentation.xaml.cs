using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIOCSP
{
    public partial class PKIOCSPPresentation : UserControl
    {
        public PKIOCSPPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(string status, string serial)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = status;
                StatusText.Foreground = status == "GOOD"
                    ? Brushes.Green
                    : status == "REVOKED" ? Brushes.Firebrick : Brushes.DarkSlateGray;
                SerialText.Text = "Serial: " + serial;
            });
        }
    }
}
