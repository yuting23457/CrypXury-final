using System.Windows;
using System.Windows.Controls;

namespace CrypTool.Plugins.Attacker
{
    public partial class AttackMsg : UserControl
    {
        private readonly Attacker _attacker;

        public AttackMsg(Attacker attacker)
        {
            InitializeComponent();
            _attacker = attacker;
            DataContext = _attacker;
        }

        // Page 1: Selection for tampering or not
        private void TamperButton_Click(object sender, RoutedEventArgs e)
        {
            // Navigate to Page 3 for tampering
            Page1.Visibility = Visibility.Collapsed;
            Page2.Visibility = Visibility.Collapsed;
            Page3.Visibility = Visibility.Visible;
            Page4.Visibility = Visibility.Collapsed;

            // Update Page 3 with initial input message for tampering
            TamperedTextBox.Text = _attacker.InputMessage;
        }

        private void NoTamperButton_Click(object sender, RoutedEventArgs e)
        {
            // Navigate to Page 2 for no tampering, display output
            Page1.Visibility = Visibility.Collapsed;
            Page2.Visibility = Visibility.Visible;
            Page3.Visibility = Visibility.Collapsed;
            Page4.Visibility = Visibility.Collapsed;
            _attacker.TamperedMessage = _attacker.InputMessage;
            _attacker.continueExecute();
        }

        // Page 2: Return to main page from No Tamper output display
        private void BackToPage1Button_Click(object sender, RoutedEventArgs e)
        {
            Page1.Visibility = Visibility.Visible;
            Page2.Visibility = Visibility.Collapsed;
            Page3.Visibility = Visibility.Collapsed;
            Page4.Visibility = Visibility.Collapsed;
        }

        // Page 3: Apply tampering and navigate to Page 4 to display tampered message
        private void ApplyTamperButton_Click(object sender, RoutedEventArgs e)
        {
            // 若使用者未更改 TamperedTextBox 中的內容，顯示提示訊息
            if (TamperedTextBox.Text == _attacker.InputMessage)
            {
                WarningText.Visibility = Visibility.Visible;
            }
            else
            {
                // 隱藏警告並進入下一頁
                WarningText.Visibility = Visibility.Collapsed;
                _attacker.TamperedMessage = TamperedTextBox.Text;
                Page1.Visibility = Visibility.Collapsed;
                Page2.Visibility = Visibility.Collapsed;
                Page3.Visibility = Visibility.Collapsed;
                Page4.Visibility = Visibility.Visible;
                _attacker.continueExecute();
            }
        }  
    }
}
