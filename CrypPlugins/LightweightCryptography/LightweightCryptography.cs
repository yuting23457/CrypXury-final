using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.LightweightCryptography
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("LightweightCryptography.Properties.Resources", "KeyCaption", "KeyTooltip", "LightweightCryptography/userdoc.xml", new[] { "LightweightCryptography/images/LightweightCryptography.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]

    public class LightweightCryptography : ICrypComponent, INotifyPropertyChanged
    {
        private UserControl presentationControl;
        private LightweightCryptographySettings settings;

        public LightweightCryptography()
        {
            presentationControl = new LightweightCryptographyControl();
        }

        public UserControl GetPresentation()
        {
            return presentationControl;
        }

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;

        protected void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        public void PreExecution() { }

        public void Execute() { }

        public void PostExecution() { }

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        public UserControl Presentation => GetPresentation();

        public ISettings Settings => settings;
    }

    // UserControl
    public class LightweightCryptographyControl : UserControl
    {
        private int currentSlideIndex = 0;
        private Image slideImage;
        private List<string> slideImages;

        private Button nextButton;
        private Button previousButton;

        public LightweightCryptographyControl()
        {
            slideImages = new List<string>
            {
                "images/112-1-CryptoNS_8E-Ch14(1).png",
                "images/112-1-CryptoNS_8E-Ch14(2).png",
                "images/112-1-CryptoNS_8E-Ch14(3).png",
                "images/112-1-CryptoNS_8E-Ch14(4).png",
                "images/112-1-CryptoNS_8E-Ch14(5).png",
                "images/112-1-CryptoNS_8E-Ch14(6).png",
                "images/112-1-CryptoNS_8E-Ch14(7).png",
                "images/112-1-CryptoNS_8E-Ch14(8).png",
                "images/112-1-CryptoNS_8E-Ch14(9).png",
                "images/112-1-CryptoNS_8E-Ch14(10).png",
                "images/112-1-CryptoNS_8E-Ch14(11).png",
                "images/112-1-CryptoNS_8E-Ch14(12).png",
                "images/112-1-CryptoNS_8E-Ch14(13).png",
                "images/112-1-CryptoNS_8E-Ch14(14).png",
                "images/112-1-CryptoNS_8E-Ch14(15).png",
                "images/112-1-CryptoNS_8E-Ch14(16).png",
                "images/112-1-CryptoNS_8E-Ch14(17).png",
                "images/112-1-CryptoNS_8E-Ch14(18).png",
                "images/112-1-CryptoNS_8E-Ch14(19).png",
                "images/112-1-CryptoNS_8E-Ch14(20).png",
                "images/112-1-CryptoNS_8E-Ch14(21).png",
                "images/112-1-CryptoNS_8E-Ch14(22).png",
                "images/112-1-CryptoNS_8E-Ch14(23).png",
                "images/112-1-CryptoNS_8E-Ch14(24).png",
                "images/112-1-CryptoNS_8E-Ch14(25).png",
                "images/112-1-CryptoNS_8E-Ch14(26).png",
                "images/112-1-CryptoNS_8E-Ch14(27).png",
                "images/112-1-CryptoNS_8E-Ch14(28).png",
                "images/112-1-CryptoNS_8E-Ch14(29).png",
                "images/112-1-CryptoNS_8E-Ch14(30).png",
                "images/112-1-CryptoNS_8E-Ch14(31).png",
                "images/112-1-CryptoNS_8E-Ch14(32).png",
                "images/112-1-CryptoNS_8E-Ch14(33).png",
                "images/112-1-CryptoNS_8E-Ch14(34).png",
                "images/112-1-CryptoNS_8E-Ch14(35).png",
                "images/112-1-CryptoNS_8E-Ch14(36).png",
                "images/112-1-CryptoNS_8E-Ch14(37).png",
                "images/112-1-CryptoNS_8E-Ch14(38).png",
                "images/112-1-CryptoNS_8E-Ch14(39).png",
                "images/112-1-CryptoNS_8E-Ch14(40).png",
                "images/112-1-CryptoNS_8E-Ch14(41).png",
                "images/112-1-CryptoNS_8E-Ch14(42).png",
                "images/112-1-CryptoNS_8E-Ch14(43).png",
                "images/112-1-CryptoNS_8E-Ch14(44).png",
                "images/112-1-CryptoNS_8E-Ch14(45).png",
                "images/112-1-CryptoNS_8E-Ch14(46).png",
                "images/112-1-CryptoNS_8E-Ch14(47).png",
                "images/112-1-CryptoNS_8E-Ch14(48).png",
                "images/112-1-CryptoNS_8E-Ch14(49).png",
                "images/112-1-CryptoNS_8E-Ch14(50).png",
                "images/112-1-CryptoNS_8E-Ch14(51).png",
                "images/112-1-CryptoNS_8E-Ch14(52).png",
                "images/112-1-CryptoNS_8E-Ch14(53).png",
                "images/112-1-CryptoNS_8E-Ch14(54).png",
                "images/112-1-CryptoNS_8E-Ch14(55).png",
                "images/112-1-CryptoNS_8E-Ch14(56).png",
                "images/112-1-CryptoNS_8E-Ch14(57).png",
                "images/112-1-CryptoNS_8E-Ch14(58).png",
                "images/112-1-CryptoNS_8E-Ch14(59).png",
                "images/112-1-CryptoNS_8E-Ch14(60).png",
                "images/112-1-CryptoNS_8E-Ch14(61).png",
                "images/112-1-CryptoNS_8E-Ch14(62).png",
                "images/112-1-CryptoNS_8E-Ch14(63).png",
                "images/112-1-CryptoNS_8E-Ch14(64).png",
                "images/112-1-CryptoNS_8E-Ch14(65).png",
                "images/112-1-CryptoNS_8E-Ch14(66).png",
                "images/112-1-CryptoNS_8E-Ch14(67).png",
                "images/112-1-CryptoNS_8E-Ch14(68).png",
                "images/112-1-CryptoNS_8E-Ch14(69).png",
                "images/112-1-CryptoNS_8E-Ch14(70).png",
                "images/112-1-CryptoNS_8E-Ch14(71).png",
                "images/112-1-CryptoNS_8E-Ch14(72).png",
                "images/112-1-CryptoNS_8E-Ch14(73).png"
            };

            slideImage = new Image { Width = 800, Height = 600 };
            UpdateSlide();

            var buttonStyle = new Style(typeof(Button));
            buttonStyle.Setters.Add(new Setter(Button.BackgroundProperty, Brushes.LightSteelBlue));
            buttonStyle.Setters.Add(new Setter(Button.ForegroundProperty, Brushes.White));
            buttonStyle.Setters.Add(new Setter(Button.FontWeightProperty, FontWeights.Bold));
            buttonStyle.Setters.Add(new Setter(Button.PaddingProperty, new Thickness(10)));
            buttonStyle.Setters.Add(new Setter(Button.MarginProperty, new Thickness(5)));
            buttonStyle.Setters.Add(new Setter(Button.BorderBrushProperty, Brushes.Gray));
            buttonStyle.Setters.Add(new Setter(Button.BorderThicknessProperty, new Thickness(2)));

            nextButton = new Button { Content = "Next Page", Style = buttonStyle };
            nextButton.Click += NextButton_Click;

            previousButton = new Button { Content = "Previous Page", Style = buttonStyle };
            previousButton.Click += PreviousButton_Click;

            var mainPanel = new StackPanel { Orientation = Orientation.Vertical };

            var buttonPanel = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            buttonPanel.Children.Add(previousButton);
            buttonPanel.Children.Add(nextButton);

            mainPanel.Children.Add(buttonPanel);
            mainPanel.Children.Add(slideImage);

            this.Content = mainPanel;

            UpdateButtons();
        }

        private void NextButton_Click(object sender, RoutedEventArgs e)
        {
            if (currentSlideIndex < slideImages.Count - 1)
            {
                currentSlideIndex++;
                UpdateSlide();
            }
        }

        private void PreviousButton_Click(object sender, RoutedEventArgs e)
        {
            if (currentSlideIndex > 0)
            {
                currentSlideIndex--;
                UpdateSlide();
            }
        }

        private void UpdateSlide()
        {
            try
            {
                var imagePath = $"pack://application:,,,/LightweightCryptography;component/{slideImages[currentSlideIndex]}";
                slideImage.Source = new BitmapImage(new Uri(imagePath, UriKind.Absolute));
            }
            catch (Exception ex)
            {
                MessageBox.Show($"無法顯示圖片: {ex.Message}");
            }

            UpdateButtons();
        }

        private void UpdateButtons()
        {
            if (previousButton != null && nextButton != null)
            {
                previousButton.IsEnabled = currentSlideIndex > 0;
                nextButton.IsEnabled = currentSlideIndex < slideImages.Count - 1;

                previousButton.Background = previousButton.IsEnabled ? Brushes.LightSteelBlue : Brushes.LightGray;
                nextButton.Background = nextButton.IsEnabled ? Brushes.LightSteelBlue : Brushes.LightGray;
            }
        }
    }
}
