using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.Collections.Generic;
using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using System.Windows.Media;

namespace CrypTool.Plugins.InformationSecurity
{

    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("InformationSecurity.Properties.Resources", "KeyCaption", "KeyTooltip", "InformationSecurity/userdoc.xml", new[] { "InformationSecurity/images/InformationSecurity.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class InformationSecurity : ICrypComponent
    {
        private UserControl presentationControl;
        private InformationSecuritySettings settings;

        public InformationSecurity()
        {
            presentationControl = new InformationSecurityControl();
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
    public class InformationSecurityControl : UserControl
    {
        private int currentSlideIndex = 0;
        private Image slideImage;
        private List<string> slideImages;

        private Button nextButton;
        private Button previousButton;

        public InformationSecurityControl()
        {
            slideImages = new List<string>
            {
                "images/1.png",
                "images/2.png",
                "images/3.png",
                "images/4.png",
                "images/5.png",
                "images/6.png",
                "images/7.png",
                "images/8.png",
                "images/9.png",
                "images/10.png",
                "images/11.png",
                "images/12.png",
                "images/13.png",
                "images/14.png",
                "images/15.png",
                "images/16.png",
                "images/17.png",
                "images/18.png",
                "images/19.png",
                "images/20.png",
                "images/21.png",
                "images/22.png",
                "images/23.png",
                "images/24.png",
                "images/25.png",
                "images/26.png",
                "images/27.png",
                "images/28.png"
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
                var imagePath = $"pack://application:,,,/InformationSecurity;component/{slideImages[currentSlideIndex]}";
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