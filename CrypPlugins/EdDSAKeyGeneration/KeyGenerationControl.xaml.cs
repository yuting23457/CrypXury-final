using System;
using System.Windows;
using System.Windows.Controls;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.EdDSAKeyGeneration
{
    public partial class KeyGenerationControl : UserControl
    {
        private readonly EdDSAKeyGeneration _keygenerate;

        public KeyGenerationControl(EdDSAKeyGeneration keygenerate)
        {
            InitializeComponent();
            _keygenerate = keygenerate;
            DataContext = _keygenerate;
        }
        private void CurveComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            // Display hash function, b, c based on selected curve
            if (CurveComboBox.SelectedItem is ComboBoxItem selectedItem)
            {
                string curveName = selectedItem.Content.ToString();
                switch (curveName)
                {
                    case "Ed25519":
                        HashTextBlock.Text = "SHA-512";
                        BTextBlock.Text = "256 bits";  // Example: Ed25519 uses a 256-bit private key
                        CTextBlock.Text = "8";        // Ed25519 cofactor (default)
                        break;

                    case "Ed448":
                        HashTextBlock.Text = "SHA-512";  // Example: Ed448 uses SHA-512 as hash function
                        BTextBlock.Text = "448 bits";    // Ed448 uses a 448-bit private key
                        CTextBlock.Text = "4";          // Ed448 cofactor (default)
                        break;
                }
            }
        }

        private void GenerateKeyButton_Click(object sender, RoutedEventArgs e)
        {
            // 檢查是否選擇了曲線
            if (CurveComboBox.SelectedItem == null)
            {
                // 顯示紅色警告訊息
                ErrorTextBlock.Visibility = Visibility.Visible;
                ErrorTextBlock.Text = "Please select a curve before generating the key!";
            }
            else
            {
                string selectedCurve = ((ComboBoxItem)CurveComboBox.SelectedItem).Content.ToString();
                if (selectedCurve == "Ed25519")
                {
                    GenerateEd25519Key();
                }
                else if (selectedCurve == "Ed448")
                {
                    GenerateEd448Key();
                }

                // 隱藏錯誤訊息
                ErrorTextBlock.Visibility = Visibility.Collapsed;

                // 切換到Page 2
                Page1.Visibility = Visibility.Collapsed;
                Page2.Visibility = Visibility.Visible;
            }
            _keygenerate.continueExecute();
        }



        private void GenerateEd25519Key()
        {
            var keyGenerationParameters = new Ed25519KeyGenerationParameters(new SecureRandom());
            var keyPairGenerator = new Ed25519KeyPairGenerator();
            keyPairGenerator.Init(keyGenerationParameters);
            var keyPair = keyPairGenerator.GenerateKeyPair();

            Ed25519PrivateKeyParameters privateKey = (Ed25519PrivateKeyParameters)keyPair.Private;
            Ed25519PublicKeyParameters publicKey = (Ed25519PublicKeyParameters)keyPair.Public;

            CurveTypeTextBox.Text = "Ed25519";
            _keygenerate.Curve=CurveTypeTextBox.Text;
            HashTextBlock.Text = "SHA-512";
            BTextBlock.Text = "256 bits";
            CTextBlock.Text = "8";

            // Store keys (as an example)
            _keygenerate.PublicKey = BitConverter.ToString(publicKey.GetEncoded()).Replace("-", "");
            _keygenerate.PrivateKey = BitConverter.ToString(privateKey.GetEncoded()).Replace("-", "");
        }

        private void GenerateEd448Key()
        {
            var keyGenerationParameters = new Ed448KeyGenerationParameters(new SecureRandom());
            var keyPairGenerator = new Ed448KeyPairGenerator();
            keyPairGenerator.Init(keyGenerationParameters);
            var keyPair = keyPairGenerator.GenerateKeyPair();

            Ed448PrivateKeyParameters privateKey = (Ed448PrivateKeyParameters)keyPair.Private;
            Ed448PublicKeyParameters publicKey = (Ed448PublicKeyParameters)keyPair.Public;

            CurveTypeTextBox.Text = "Ed448";
            _keygenerate.Curve = CurveTypeTextBox.Text;
            HashTextBlock.Text = "SHAKE-256";
            BTextBlock.Text = "448 bits";
            CTextBlock.Text = "4";

            // Store keys (as an example)
            _keygenerate.PublicKey = BitConverter.ToString(publicKey.GetEncoded()).Replace("-", "");
            _keygenerate.PrivateKey = BitConverter.ToString(privateKey.GetEncoded()).Replace("-", "");
        }
        private void ReturnToPage1Button_Click(object sender, RoutedEventArgs e)
        {
            // Return to Page1 to select a different curve
            Page1.Visibility = Visibility.Visible;
            Page2.Visibility = Visibility.Collapsed;
        }
    }
}