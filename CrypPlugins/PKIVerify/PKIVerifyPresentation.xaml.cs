using System.Windows.Controls;
using System.Windows.Media;

namespace CrypTool.Plugins.PKIVerify
{
    public partial class PKIVerifyPresentation : UserControl
    {
        public PKIVerifyPresentation()
        {
            InitializeComponent();
        }

        public void UpdateChecklist(string checklist, string result)
        {
            Dispatcher.Invoke(() =>
            {
                ChecklistText.Text = string.IsNullOrWhiteSpace(checklist) ? "Waiting..." : checklist;
                ResultText.Text = result;
                ResultText.Foreground = result == "VALID"
                    ? Brushes.Green
                    : result == "SKIPPED" ? Brushes.DarkSlateGray : Brushes.Firebrick;
            });
        }
    }
}
