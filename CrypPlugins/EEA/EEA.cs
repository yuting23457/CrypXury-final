using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.EEA
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("EEA.Properties.Resources", "PluginCaption", "PluginTooltip", "EEA/userdoc.xml", new[] { "EEA/images/EEA.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class EEA : ICrypComponent
    {
        #region Data Properties

        [PropertyInfo(Direction.InputData, "InputACaption", "InputATooltip")]
        public int InputA { get; set; }

        [PropertyInfo(Direction.InputData, "InputBCaption", "InputBTooltip")]
        public int InputB { get; set; }

        [PropertyInfo(Direction.OutputData, "OutputGcdCaption", "OutputGcdTooltip")]
        public int OutputGcd { get; private set; }

        [PropertyInfo(Direction.OutputData, "OutputXCaption", "OutputXTooltip")]
        public int OutputX { get; private set; }

        [PropertyInfo(Direction.OutputData, "OutputYCaption", "OutputYTooltip")]
        public int OutputY { get; private set; }

        #endregion

        #region Private Variables

        private readonly EEASettings _settings;

        #endregion

        #region Constructor

        public EEA()
        {
            _settings = new EEASettings();
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution() {}

        public void Execute()
        {
            try
            {
                int a = InputA;
                int b = InputB;
                int x = 0, y = 1, lastX = 1, lastY = 0;

                // Calculate the GCD of a and b
                int gcd = CalculateGcd(a, b);
                if (gcd != 1)
                {
                    GuiLogMessage($"Warning: Input values {a} and {b} are not coprime. Their GCD is {gcd}.", NotificationLevel.Warning);
                }

                while (b != 0)
                {
                    int quotient = a / b;
                    int remainder = a % b;

                    a = b;
                    b = remainder;

                    int tempX = x;
                    x = lastX - quotient * x;
                    lastX = tempX;

                    int tempY = y;
                    y = lastY - quotient * y;
                    lastY = tempY;
                }

                OutputGcd = a;
                OutputX = lastX;
                OutputY = lastY;

                OnPropertyChanged(nameof(OutputGcd));
                OnPropertyChanged(nameof(OutputX));
                OnPropertyChanged(nameof(OutputY));

                // Update progress if necessary
                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); 
               
                OnPluginStatusChanged?.Invoke(this, new StatusEventArgs(StatusChangedMode.Presentation));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error in EEA component: {ex.Message}", NotificationLevel.Error);
            }
        }


        private int CalculateGcd(int a, int b)
        {
            while (b != 0)
            {
                int remainder = a % b;
                a = b;
                b = remainder;
            }
            return a;
        }

        public void PostExecution() {}

        public void Stop() {}

        public void Initialize() {}

        public void Dispose(){}

        public event PropertyChangedEventHandler PropertyChanged;

        public void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        #endregion
    }
}
