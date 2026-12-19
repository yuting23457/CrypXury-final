using System.Windows.Controls;

namespace CrypTool.Plugins.PKICAKeyGenerator
{
    public partial class PKICAKeyGeneratorPresentation : UserControl
    {
        public PKICAKeyGeneratorPresentation()
        {
            InitializeComponent();
        }

        public void UpdateStatus(string issuer, string algorithm)
        {
            Dispatcher.Invoke(() =>
            {
                IssuerText.Text = "Issuer: " + issuer;
                AlgorithmText.Text = "Algorithm: " + algorithm;
                StatusText.Text = "CA key pair generated";
            });
        }
    }
}
